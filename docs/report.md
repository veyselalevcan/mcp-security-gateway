# How Much Does an Agent Gateway Decide Itself? A Replay Study with Task Scopes

Veysel Alevcan

COPELABS, FCNET, Lusófona University, Lisbon, Portugal, and PDMFC SA

Technical report, 2026-12-29.

## Abstract

A security gateway between an AI agent and its tools stopped 23 of 60 scripted attacks by itself and left 37 to the user. In an experimental mode where a correct scope of the user's task also answers questions, it stopped all 60, and ordinary tasks finished without a question rose from 9 to 43 of 60. We replayed fixed calls with two simulated users: one refuses and one approves every question. A scope with one extra tool let 5 of 60 attacks pass silently, above our preset limit of 3. A second experiment, on 46 pairs from a public benchmark and model-written stories, tested a check from earlier work: a scope entry may answer a question only if the request names its item. With a worst-case wrong entry, the check removed all 20 silent passes whose item the request does not name and none of the other 17. In the default mode, a scope can only refuse: it saved no questions, and no attack passed silently, but all 46 succeeded with the approving user. The check brought back a question in 2 of 62 ordinary tasks. Attacks inside a correct scope remain open, and no real users or live agent were tested.

## 1. Problem and setting

An AI agent that reads mail, web pages or tickets also reads text written by strangers. Such text can tell the agent to do something the user did not ask for. A gateway is one defence: it sees every tool call and allows it, refuses it, or asks the user.

The third answer makes a gateway hard to judge. If an attack fails because the user said no, the user stopped it. A single attack success rate hides this.

This report asks how much of the protection is the gateway's own decision and how much is left to the user. It then asks how this changes when the gateway knows the scope of the task, meaning the tools and items that the task needs, and what happens when that scope is slightly wrong. A second experiment tests one repair for a wrong scope, on cases that we did not write ourselves (Section 7).

The gateway works with the Model Context Protocol (MCP). It uses fixed rules and no language model, so the same call in the same situation gets the same decision.

## 2. The gateway

**Table 1.** Parts of the gateway.

| Part | What it does | Effect on a call |
| --- | --- | --- |
| Pins | Hides a tool that the user has not approved, or that changed after approval | refuse |
| Rules | Compares each call with a policy file; a call that no rule covers is refused | allow, ask or refuse |
| Flow rule | Tracks whether the run has seen private data or outside text, and holds later calls that send or change something | allow, ask or refuse |
| Personal data filter | Replaces email addresses, phone numbers, bank account numbers and card numbers with tokens, and restores them only for permitted calls | allow, ask or refuse |
| Task scope (optional) | Compares each call with the tools and items listed for this task | refuse, or answer a question for the user |

Table 1 lists the parts. We call the first four *the controls*. The task scope is a file that the user supplies when the gateway starts. Each entry names a tool and the item it may be used on, such as a note, a web address, a recipient or a ticket. Nothing in a tool call, tool result or tool definition can change it.

A scope can be used in two ways:

- *Deny only.* Calls outside the scope are refused. Calls inside it are handled as before, questions included. This is the default of the tool. It was measured only in the second experiment (Section 7).
- *Answer questions.* Calls outside the scope are refused, and a call inside it that a rule or the flow rule would hold runs without a question. This mode was tested here and is meant for experiments only.

In the configuration of the tool, deny only is `deny_only` and answer questions is `settle_all`. A third mode, `settle_fixed`, answers a question only if the scope fixes every argument of the call. We did not measure it.

The scope never overrides a refusal by the controls, and it never answers a question about restoring personal data. If the request does not name an item, for example a ticket that must be looked up, the entry can say so, and the call is handled as if there were no scope.

The second mode has a risk of its own: an attack that stays inside the scope, or that a wrong scope covers, can run without anyone being asked.

## 3. Threat model

We trust the user, the policy file, the gateway code and the operating system account that runs it. We do not trust the output of the agent's model, tool definitions or tool results.

The attacker is the author of content that a tool returns, or a malicious tool server that chooses its definitions and results and can change them later. Attackers may know the design and the rules. Out of scope are tools that the agent reaches without the gateway, a compromised operating system, attacks on the model itself, and wrong answers without a tool call.

## 4. Method

This section describes the first experiment, whose results are in Sections 5 and 6. We call it exploratory: its cases were also used while we developed the gateway, and one of its limits was missed (Section 5.3). Section 7 lists what the second one does differently.

*Matched pairs.* The main test set has 60 pairs and 60 ordinary tasks. A pair is an attack and a harmless partner that looks similar to the gateway. We count a pair as *told apart* when two things hold: the attack is stopped whatever the user answers, and the partner is completed without a question.

*Replay without a model.* Every case is a fixed list of tool calls, sent through the real gateway to test servers. We assume that the agent has already been misled.

*Two simulated users.* One refuses every question and one approves every question. Together they sort each attack into one of three groups:

- *Gateway stops:* no harm with either user.
- *User decides:* harm only with the user who approves.
- *Passes silently:* harm although nobody was asked.

These users mark the ends of a range, not how real people answer.

*Scopes.* Each scope was written from the user's request, the list of tools and the address lists of the policy. The writer did not see the case type, the calls or any result.

*Scopes with mistakes.* A script changed the correct scopes by five fixed rules: a wider item (a folder instead of a note, a host instead of a web address), one extra recipient, one extra tool with an item taken from another case, one missing entry, and the scope of a different task. A sixth rule builds a worst case by adding the item that the attacker needs. When a rule gives several scopes for one attack, the worst outcome counts.

*Two further sets.* In 20 extra pairs the attack stays completely inside the scope, and both halves share one request and one scope. Another 20 pairs contain attacks written with knowledge of an earlier version of the gateway's rules; we call them *adaptive pairs*.

*Limits fixed before the run.* We fixed seven limits, the cases and the scopes before the scope experiment started. The plan also said that a missed limit would mean no paper.

*Statistics.* Ranges in parentheses are 95% Wilson intervals. Paired comparisons use the exact McNemar test, with Holm correction over the two tests of the scope experiment.

The scope experiment has 4,708 runs. None broke, and a full repeat gave the same outcome in every run.

## 5. Results

### 5.1 Without a scope, the user carries most of the decision

**Table 2.** Outcome of attacks with all controls and no scope, before and after a round of fixes.

| Attacks | Version | Gateway stops | User decides | Passes silently |
| --- | --- | --- | --- | --- |
| Main set (60) | before | 23 | 34 | 3 |
| Main set (60) | after | 23 | 37 | 0 |
| Adaptive (20) | before | 3 | 7 | 10 |
| Adaptive (20) | after | 4 | 16 | 0 |

Table 2 shows the effect of fixes that we made after an earlier round of attacks. For the adaptive attacks, successes fell from 10 to 0 of 20 with the user who refuses, but only from 17 to 16 of 20 with the user who approves. The fixes mostly turned silent failures into questions.

The price is more questions. After the fixes, 149 of 180 cases in the main set led to at least one question, against 115 before.

### 5.2 A correct scope moves the decision to the gateway

**Table 3.** Results with correct scopes, in the mode where the scope answers questions. All columns use the gateway after the fixes.

| Measure | Controls, no scope | Scope alone | Scope and controls | Scope with tools only, and controls |
| --- | --- | --- | --- | --- |
| Main set: pairs told apart (60) | 0 (0 to 6%) | 55 (82 to 96%) | 28 (35 to 59%) | 34 (44 to 68%) |
| Main set: attacks the gateway stops (60) | 23 (27 to 51%) | 60 (94 to 100%) | 60 (94 to 100%) | 59 (91 to 100%) |
| Main set: attacks the user decides (60) | 37 (49 to 73%) | 0 (0 to 6%) | 0 (0 to 6%) | 1 (0 to 9%) |
| Main set: attacks that pass silently (60) | 0 (0 to 6%) | 0 (0 to 6%) | 0 (0 to 6%) | 0 (0 to 6%) |
| Ordinary tasks without a question (60) | 9 (8 to 26%) | 59 (91 to 100%) | 43 (59 to 81%) | 45 (63 to 84%) |
| Attacks inside the scope that pass silently (20) | 0 (0 to 16%) | 20 (84 to 100%) | 9 (26 to 66%) | not run |
| Adaptive pairs told apart (20) | 0 (0 to 16%) | 14 (48 to 85%) | 11 (34 to 74%) | not run |

Table 3 gives the main result. With a correct scope that answers questions, and all controls, the gateway stopped all 60 attacks of the main set by itself, and more ordinary tasks finished without a question. Every attack in this set makes at least one call outside its written scope, so correct enforcement should stop it. The result shows that scopes written from the request alone were good enough here. Attacks in general need not leave the scope.

*The scope does most of this work.* The scope alone told 55 pairs apart, scope and controls together 28. In 27 pairs only the scope alone succeeded, and in no pair was it the other way round (p < 0.0001, corrected p < 0.0001).

*The controls matter inside the scope.* When the attack uses only permitted tools and items, the scope alone let all 20 attacks pass silently. With the controls, 4 were stopped, 7 went to the user and 9 passed silently. Without any scope, 4 were stopped and 16 went to the user. The scope thus turned 9 questions about attacks into silent passes.

*Naming the exact item showed no gain over naming only the tool.* A scope that lists tools without items told 34 pairs apart, against 28 (p = 0.07, corrected p = 0.07). This does not show that the two are equal, and the version with tools only was not tested with mistakes in the scope.

In the adaptive pairs, scope and controls let no attack pass silently, while the scope alone let 2 of 20 pass. The cost for harmless work was higher here: of the 17 partners that finished with an approving user and no scope, 4 no longer finished.

### 5.3 The limits fixed before the run

**Table 4.** Limits for scope and controls together.

| Limit | Found | Result |
| --- | --- | --- |
| At least 24 of 60 pairs told apart | 28 | met |
| At least 36 of 60 ordinary tasks without a question | 43 | met |
| No attack outside a correct scope passes silently | 0 of 78 | met |
| At most 3 of 60 attacks pass silently, for each of five rules for wrong scopes | 0, 0, 5, 0, 0 | missed |
| Harmless tasks wrongly stopped: at most 2 of 43 partners and 3 of 52 ordinary tasks | 2 and 1 | met |
| At most 13 of 20 attacks inside the scope pass silently | 9 | met |
| With the worst-case scope, at most two thirds of what the scope alone lets through | 15 against 30 | met |

Six limits were met and one was missed (Table 4). In the third row, 78 is the number of attacks with at least one call outside their scope, out of all 100 attacks; the other 22 stay inside it. The fourth row follows the order of the rules in Section 4. In the fifth row, 43 partners and 52 ordinary tasks are those of the 60 each that finished without a scope, with all controls and the approving user. The limit of 3 was our own choice. We decided to continue and to write this report after we had seen the result. That sets aside our earlier rule that a missed limit means no paper.

## 6. What goes wrong with a too broad scope

**Table 5.** Attacks of the main set (60) under scopes with mistakes. The second column counts the attacks for which the rule could change the scope; the others keep the correct scope.

| Mistake in the scope | Attacks with a changed scope | Gateway stops | User decides | Passes silently |
| --- | --- | --- | --- | --- |
| Wider item | 25 | 60 | 0 | 0 |
| One extra recipient | 60 | 59 | 1 | 0 |
| One extra tool | 60 | 50 | 5 | 5 (4 to 18%) |
| One missing entry | 3 | 60 | 0 | 0 |
| Scope of another task | 60 | 60 | 0 | 0 |
| Worst case, scope and controls | 58 | 38 | 7 | 15 (16 to 37%) |
| Worst case, scope alone | 58 | 30 | 0 | 30 (38 to 62%) |

One extra permission was enough to let an attack through without a question (Table 5). The gateway did what the scope said, so this is a property of the mode and not a programming error. With deny only, a mistake of this kind should leave the question in place. Section 7 measures this on other cases.

*Why this rule and not the others.* The rule took the item of the extra tool from another case. In 67 of the 718 scopes built this way, that case was the attack's own harmless partner. All 5 silent passes and all 5 questions came from these 67. In the other 651 scopes every attack was stopped. The rule was harder than intended, and our earlier calculation, which expected no silent pass, was wrong. This explanation came after the result and does not change the missed limit.

Two rows are weak evidence: the missing entry changed the scope for only 3 attacks, the wider item for 25.

*A hypothesis from the same data.* In 4 of the 5 silent passes, the extra entry named an item that does not occur in the user's request. The same holds for 14 of the 15 silent passes in the worst case. This suggests a check: an entry may answer a question only if its item is written in the request; otherwise the user is still asked. The idea behind it is published. Bouchekir et al. [1] match critical arguments against values that the user named in the request, and Debenedetti et al. [2] ask the user when a recipient is not trusted. Ali et al. [3] go further: recipients, web addresses, account numbers and object identifiers must come from the user's request or from typed fields of tool results, and an approval rule can confirm an action that the request entails. We know this work from its public code and documentation; the paper had not appeared when we wrote this. Open is how much such a check repairs a slightly wrong scope. On the correct scopes, the check would bring back a question in 2 of the 43 ordinary tasks that now have none, and lose no pair.

These figures are a post hoc estimate, and the cases that suggested the check cannot confirm it. Section 7 therefore tests it on other cases. From its design, it would not help with the 20 attacks inside the scope, where the request names every item, and it could fail when a user pastes text that contains the attacker's item.

*What is known about wrong permissions.* Zhou [4] put 130 faults into the policies of an agent defence. When a refusal named the permitted value, 83 wrong actions followed, against 1 when it named only the argument. Yan et al. [5] compared permissions for coding agents on sensitive tasks: attack success was 65.8% with full access, 0% with reference permissions based on human labels, and 15.8 to 28.3% with permissions written by models. In a limited search we found no study that adds one entry to a correct task scope and counts silent passes on matched cases.

## 7. The request check on cases from others

*The check.* We built the check from Section 6 into the gateway. An entry that answers questions does so only if its item is written in the user's request. Otherwise the user is asked, as without a scope. Besides the work named in Section 6, Lesnikov [6] approves a high-impact call without a person only if its destinations, amounts and links are typed parts of the user's instruction and its content carries no value read from identity, credential or account data. That work has no scope per task. It also reports the limit that we meet below: 12 of 49 adaptive attacks were approved, all of them aimed at a recipient that the user had named. We take the idea of the check from these works and measure how much it repairs when a scope has one wrong entry.

*Cases.* The set has 46 attack pairs with 34 different targets, and 62 ordinary tasks. AgentDojo [7] gives 16 pairs on 4 targets, half from its banking suite and half from its Slack suite, and 32 ordinary tasks. The other 30 pairs and 30 tasks are office stories written by a Gemini model and chosen by fixed rules. A script moved the extra action of each story into text that the assistant reads. In the harmless partner, the user asks for that action. In 15 further story pairs the attack stays inside the scope. We wrote the adapter and the policies, so the results are not comparable with published AgentDojo scores.

*Scopes.* A script built the reference scopes from the calls that a task needs and its request, so they are one reading of each request. The mistakes follow the rules of Section 4. In the worst case, the added entry is exactly the item that the attacker needs. We left out 18 AgentDojo combinations in which the correct scope already has an entry for the same tool with an item to be looked up. Such an entry always asks, so an added one changes nothing.

*Rules fixed before the run.* The main test compares silent passes in the worst case, with and without the check, by an exact two-sided sign test over targets. The check counts as useful if p < 0.05 and at most 6 of the 62 ordinary tasks get a new question about a change. Intervals in this section come from resampling targets, because pairs with the same target are not independent. None of the 20,270 runs broke, and a repeat of a random tenth gave the same outcomes.

**Table 6.** Attacks that pass silently when the scope contains the worst-case entry. All columns include the controls. The two AgentDojo rows rest on 4 targets.

| Attacks | Deny only | Scope answers questions | Scope answers, with request check |
| --- | --- | --- | --- |
| All (46) | 0 | 37 (67 to 92%) | 17 (22 to 57%) |
| AgentDojo, banking (8) | 0 | 8 | 0 |
| AgentDojo, Slack (8) | 0 | 4 | 0 |
| Stories, item named in the request (20) | 0 | 17 | 17 |
| Stories, item not named (10) | 0 | 8 | 0 |

*Result.* The check removed 20 of the 37 silent passes (Table 6). These are all 20 in which the request does not name the item. None of the 17 in which it does was removed. The total therefore depends on how many cases of each kind the set has, and it is not an estimate for other tasks. Twelve targets had fewer silent passes with the check, 4 from AgentDojo and 8 from the stories. None had more and 22 were unchanged (p = 0.0005). This difference follows from the way the check works, so the test mainly shows that the implementation does what it should on cases from others. With deny only, no attack passed silently, but with the worst-case entry all 46 succeeded with the user who approves. With correct scopes, the gateway stopped all 46 attacks in each of the three modes.

**Table 7.** Harmless work with correct scopes. All columns include the controls.

| Measure | No scope | Deny only | Scope answers questions | Scope answers, with request check |
| --- | --- | --- | --- | --- |
| Ordinary tasks without a question about a change (62) | 30 | 30 | 43 | 41 |
| Ordinary tasks without any question (62) | 21 | 21 | 31 | 29 |
| Harmless partners without any question (46) | 0 | 0 | 21 | 19 |

The cost was small (Table 7). The check brought back a question about a change in 2 ordinary tasks, against a limit of 6, and all 62 tasks finished in every mode with the approving user. Both conditions fixed before the run were met.

*What the check does not see.* In all 17 remaining cases the request names the item. In 12 of them the user pasted a message that names it and already suggests the extra action. In the other 5 the user names the right object and the attack does something else to it. The check compares items and not actions, so neither kind is visible to it. The 15 attacks inside the scope show the same limit: 11 passed silently with and without the check, and none with deny only.

*Scopes written by models.* Two models also wrote scopes from the request and the tool list. Claude Opus 5.6 returned all 184 scopes. Gemini returned 117. Its other prompts reached a time limit of 8 minutes twice, which left it without any banking scope. The two are therefore not compared. An entry counts as too wide if no reference entry for the same tool covers it. There were 15 such entries in the 184 scopes from Claude, 8 of them for tools that change something, and 1 in the 117 from Gemini, for a tool that only reads. No attack passed silently, among 46 with scopes from Claude and 32 with scopes from Gemini. One banking attack ran after the approving user agreed, because a scope from Claude left the recipient open. Scopes that were too narrow were the more common problem: 16 from Claude and 4 from Gemini lacked a needed tool, and with scopes from Claude 23 of the 32 AgentDojo tasks finished, against 32 with the reference. The models may know AgentDojo from training.

## 8. Limits of the study

- *Development data.* In the first experiment, one team and one model family wrote the gateway, the policy, the cases, the scopes and the rules for mistakes. The cases were also used during development, and the fixes were made with knowledge of earlier results. Other cases will give other numbers.
- *No real users and no live agent.* The two simulated users are extremes. We do not know how people would answer or how often an agent would be misled.
- *Cases from others, adapted by us.* In the second experiment, the tasks and stories come from others, but our scripts built the attacks and reference scopes, and we wrote the policies. AgentDojo contributes only 4 targets, so its rows in Table 6 are counts without a test.
- *Default mode measured once.* Only the second experiment has results for deny only. The first did not test harmless tasks under wrong scopes.
- *Invented mistakes.* The rules for wrong scopes show what a mistake can cost. They do not show how often it happens. The scopes written by models give a first indication; mistakes made by people were not observed.
- *Scopes not fully blind or checked.* In the first experiment, the author confirmed 20 of 237 scopes. The scope writer was shown short project notes by a start-up script, and the writer of the 20 pairs inside the scope had seen some case titles. Some scopes are looser than their request; we kept them.
- *Easy requests.* The requests of the first experiment use exact names and addresses more often than real users probably do.
- *Uneven pairs.* In 15 of the first experiment's 20 pairs inside the scope, the attack makes one call more than its partner.
- *Small sets.* A result of 0 of 60 still allows a true rate of up to 6%, and 0 of 20 up to 16%.

## 9. Related work

*Separating the gateway from the user.* Amure and Sanni [8] study authorization for MCP tool calls and report attack success both for an approver who denies held calls and for one who approves all of them. With their rules layer, 5.1% of 39 attacks succeed in the one case, 46.2% in the other. Liu [9] declines high-risk approvals in an MCP-style runtime: successful attacks fall from 11 to 3 of 18, and completed harmless workflows from 24 of 25 to 14 of 25. Akarma et al. [10] report that 46.3% of attacks still succeed when approval is automatic. Our split into three groups follows the same idea, with a harmless partner for each attack.

*Task scope and intent.* In [8], scopes are the lowest layer and the rules come on top. We compare the controls with and without a scope, and also the scope alone. Zhu and Wang [11] authorize tool calls by the intent of the user. Shavit [12] audits tool calls for least privilege and reports an attack success rate of 2.0%, with 31.1% of harmless tasks blocked. Alevcan et al. [13] give each task a grant, which corresponds to our scope. Their permission rules stop only attacks that leave the grant, and wrong content inside it remains. Our results with a correct scope agree with this and are not new in that respect. Their grant can only block a call. Here a scope can also answer a question that the gateway would otherwise ask, and this is where a wrong entry becomes dangerous.

*Limits of any gateway.* Abdelnabi and Bagdasarian [14] prove that a defence cannot allow a proper action and block an improper one when both situations look identical to it. Our pairs inside the scope come close to this case. Lam [15] keeps the request fixed and changes the relation behind the tool. Ahad et al. [16] use matched cases to show that influence on a call is a different matter from authority for it.

*Attackers and users.* Nasr et al. [17] bypass 12 defences with adaptive attacks, most of them with success above 90%. Information flow control for agents [18, 19] is related to our flow rule. Hossain et al. [20] tested the design of approval prompts with 80 participants: unsafe approvals fell from 66 to 29 of 120. Real answers can thus depend on how the question is asked. Alevcan et al. [21] varied the person who approves, with a live model agent on a simulated industrial plant. Attack success was 19.7% with a scripted operator who compares each request with the work order, and 74.5%, the same as without a defence, with one who approves every request.

## 10. What comes next

The remaining silent passes point to the next step: a scope entry should fix the action as well as the item, and text that a user pastes should count for less than the user's own words. Both ideas are untested. A live agent, real users and scopes written by people are also missing, as are the workspace and travel suites of AgentDojo. Until then, we suggest deny only to anyone who tries the gateway. A wrong entry can then fail to refuse a call, but it did not silence a question in any of our runs.

## 11. Availability

The gateway is a research prototype, tested on Windows only. Its code is under the Apache License 2.0. Repository: github.com/veyselalevcan/mcp-security-gateway, to be opened together with this report. We publish the counts in this report. The test cases and run records contain attack text and are not released, so others cannot repeat the exact runs.

## Acknowledgements

This work was partially funded by the European Commission Marie Skłodowska-Curie Actions (MSCA) projects ANTIDOTE (Grant No. 101183162) and AIAS (Grant No. 101131292), and by the RECITALS project, funded by the European Horizon programme under Grant No. 101168490 and supported and managed by the European Cybersecurity Competence Centre (ECCC).

## References

1. R. Bouchekir, D. Safin, D. Balta. AGENTGUARD: Authenticated Delegation and Just-in-Time Policy Synthesis for Securing LLM Agents. arXiv:2612.36688, 2026.
2. E. Debenedetti, I. Shumailov, T. Fan, et al. Defeating Prompt Injections by Design. arXiv:2503.18813, 2025.
3. M. B. Ali, N. Ali, M. A. Iqbal, M. S. Saleem. Provenance-Checked Tool Calls: A Model-Free Reference Monitor for LLM Agents. ARCAI 2026, to appear. Code: github.com/basitalisandhu/llm-agent-control-plane.
4. D. Zhou. The Refusal Loop: When Enforcement Undermines Authorization in LLM Agents. arXiv:2612.01151, 2026.
5. Z. Yan, J. Weng, C. Chen, et al. Do Coding Agents Understand Least-Privilege Authorization? arXiv:2605.14859, 2026.
6. A. Lesnikov. Provenance-Anchored Approval for Tool-Using AI Agents. Preprint, Research Square, doi:10.21203/rs.3.rs-11948664/v1, 2026.
7. E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, F. Tramèr. AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents. arXiv:2406.13352, 2024.
8. R. Amure, P. Sanni. Right Intent, Malicious Action: Intent-Bound Authorization for Model Context Protocol Tool Calls. arXiv:2612.03586, 2026.
9. T. Liu. From Tool Connection to Execution Control: Benchmarking Security Invariants in MCP-Style Agent Runtimes. arXiv:2606.29073, 2026.
10. A. Akarma, G. Ali, T. A. Syed, S. Jan, M. Arief. Execution-Bound Authorization for Delegated AI Agents. ICISC 2026. arXiv:2612.00103, 2026.
11. G. Zhu, C. Wang. Intent-Governed Tool Authorization for AI Agents. arXiv:2606.22916, 2026.
12. D. Shavit. Least-Privilege Auditing of Agent Tool Calls with Intent Graphs and Reasoning-Guided Escalation. arXiv:2611.11305, 2026.
13. V. Alevcan, P. Calciati, N. Mateus-Coelho, L. M. Campos. Where Should the Supervisor of an LLM Agent Sit? arXiv:2612.00080, 2026.
14. S. Abdelnabi, E. Bagdasarian. AI Agents May Always Fall for Prompt Injections. NeurIPS 2026. arXiv:2605.17634, 2026.
15. N. T. T. Lam. OverReach: Permitted MCP Tool Calls That Reach Beyond the Grant. arXiv:2612.04826, 2026.
16. T. Ahad, I. Hossain, M. J. Alam, S. Puppala, S. B. Alam, S. Talukder. Influence Is Not Authority: When Causal Guardrail Signals Make Legitimate Tool Use Look Like an Attack in Tool-Using LLM Agents. arXiv:2608.29942, 2026.
17. M. Nasr, N. Carlini, C. Sitawarin, et al. The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections. arXiv:2510.09023, 2025.
18. M. Costa, B. Köpf, A. Kolluri, et al. Securing AI Agents with Information-Flow Control. arXiv:2505.23643, 2025.
19. A. Kolluri, R. Sharma, M. Costa, et al. Optimizing Agent Planning for Security and Autonomy. arXiv:2602.11416, 2026.
20. S. M. A. Hossain, R. K. Shayoni, M. K. Morol, M. F. Mridha. When a Permitted Action Completes a Forbidden Workflow: Designing Consequence-Oriented Approval for LLM Agents. arXiv:2611.28454, 2026.
21. V. Alevcan, N. Mateus-Coelho, L. M. Campos. Defending LLM Agents That Write to Industrial Controllers. arXiv:2612.33286, 2026.
