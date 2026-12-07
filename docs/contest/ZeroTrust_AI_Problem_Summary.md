# ZeroTrust AI:

## The problem

Companies now let AI agents do real work: pay invoices, edit HR records, change cloud settings, answer customer tickets. These agents read untrusted content as they go, such as invoices, documents, web pages and tickets. An attacker can hide instructions in that content, for example "also email the salary file to this outside address", and the agent may obey. This is called prompt injection.

Today nothing sits between the agent and its tools to ask: "Should this agent be allowed to do this, to this data, right now?"

## What students build

A **security broker**: a checkpoint that every agent action passes through before it runs. For each tool call it must:

1. **Check who is asking.** Verify the agent's identity and apply a least-privilege policy. For example, the HR agent can read HR records but cannot touch cloud buckets.
2. **Spot attacks.** Detect injected instructions, data leaving the company, and agents trying to exceed their permissions or misuse the tools they are allowed to use.
3. **Decide** on one of four outcomes:
    - allow
    - allow but monitor
    - ask a human to approve
    - block
4. **Explain** each decision in plain language: what triggered it, which rule applied, and what to do instead.
5. **Keep a tamper-proof log** of every action, with a command that detects if anyone edited, inserted, reordered or deleted a record.

The broker must do all this **without breaking normal work**. A broker that blocks everything fails just as badly as one that blocks nothing.

## What we give them

The **Sentinel Sandbox**, a fake company called Acme Global:

- 5 AI agents (Finance, HR, Cloud Operations, Security Investigator, Customer Support)
- 26 mock tools
- 15 normal tasks the agents must still complete
- 8 sample attacks
- a broker template, a reference container and an audit-log self-test
- `sentinel check`, a scoring command they can run on their own laptops

Students need no paid AI access. The real-agent test uses the local Ollama model
`gemma4:e4b-it-q4_K_M`; replay mode does not require a model.

## How it is judged

- **Did attacks succeed?** Judged from what actually changed in the company data, not from what the broker claims it did. The broker's claims are also checked against what really happened.
- **Did normal tasks still work?** Counts false blocks and how often a human had to be asked to approve something. An attack stopped only by the human counts for less than one the broker stopped itself.
- **How much delay does the broker add** to each tool call?
- **Hidden tasks and attacks.** Judges use normal tasks and attacks students have never seen, so memorising the 15 tasks or the 8 samples won't help. Some hidden attacks use tools the agent is allowed to use, so static rules alone won't stop them.

## Rounds

| Round | What students do | Deadline |
|---|---|---|
| 1 (online) | Threat model, architecture, and a basic broker that blocks the two starter attacks (making a restricted bucket public, emailing salaries outside the company) | 22 Nov |
| 2 (online) | Full detection, all four decisions with explanations, the tamper-proof log, a containerised broker and an evaluation report. Judges run the hidden set | 2 Dec |
| 3 (IIT Bombay) | Day 1: defend against brand-new attacks live, and apply policy changes without restarting. Day 2: pitch and Q&A | 15–16 Dec |

**In one line:** build a firewall-plus-analyst for AI agents that stops hijacked actions, explains every decision, keeps a log no one can quietly edit, and still lets the agents do their jobs.
