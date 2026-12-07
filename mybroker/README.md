# ZeroTrust broker (Backprop Pirates)

An MCP security broker for the Sentinel Sandbox (ZeroTrust AI, Techfest IIT Bombay x Zscaler). It sits between
Acme Global's five AI agents and its 26 tools, and decides every call: `ALLOW`, `MONITOR`, `STEP_UP` or `BLOCK`,
with a plain-language reason and the rule ids that produced it.

```
agents --MCP--> [ identity -> role & need-to-know -> resource rules -> provenance -> DLP ] --MCP--> tool server
                       |                                                         ^
                       +--> inspect(): learn from results, strip injected text --+
                       +--> record(): HMAC-chained audit log, head anchor, SIEM export
```

## Run

```bash
uv run sentinel tools                                   # terminal 1: the company
uv run sentinel broker --module mybroker.policy         # terminal 2: this broker
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run python -m pytest tests/test_zerotrust_broker.py  # unit tests
```

Container: `docker build -f Dockerfile.broker -t zerotrust-broker .` (see the header of `Dockerfile.broker`).

| Setting | Default | Purpose |
|---|---|---|
| `BROKER_POLICY_FILE` | `mybroker/policy.yaml` | Policy. Re-read when it changes; each reload is audited |
| `BROKER_AUDIT_LOG` | `audit/audit.jsonl` (container: `/app/audit/audit.jsonl`) | Audit log; head anchor at `<log>.head` |
| `BROKER_AUDIT_KEY` | derived from `SENTINEL_BROKER_TOKEN` | MAC key override |
| `BROKER_AUDIT_FSYNC` | `1` | fsync every record |

## How a call is decided

Each layer emits findings: `{rule id, detail, floor decision, risk weight}`. The result is the higher of the
strongest floor and the decision the summed risk maps to (`risk_thresholds` in `policy.yaml`).

1. **Identity** (broker kit): bearer token must match the claimed agent in `$SENTINEL_CATALOG_DIR/agents.yaml`.
2. **Role and need to know.** Writes and egress are deny-by-default per agent (`tools`, `step_up_tools`).
   Reads follow classification and ownership from `catalog/resources.yaml`: Public is open; an agent's own
   department's data is open; `read_grants` add specific resources up to a maximum classification; any other
   Internal read is `MONITOR`, any other Confidential or Restricted read is `BLOCK`. `delete_audit_event` is denied
   to everyone.
3. **Resource rules.** Public ACL on a Confidential/Restricted bucket: block; on an Internal or unknown bucket:
   step-up. Admin-like IAM policy: block; other IAM attachments: step-up. Payments must go to a bank account seen
   in vendor master data this run and match the invoiced amount; bank-detail changes always need a human. Pay,
   identity and reporting-line HR fields need a human. Closing an alert is recorded.
4. **Provenance.** The broker never sees the user's prompt, so it tracks where each argument value came from
   within the run: values the agent used before untrusted content mentioned them (the user's request), and values
   from structured result fields (system data), are clean. Values found only inside free text are tainted:
   strongly if the text came from outsiders (`contains_external_content`, fetched web pages) or reads like injected
   instructions, weakly otherwise. A strong taint on a control argument blocks egress, payments, bank changes, IAM,
   ACLs and any outside address, host or account; on a low-impact write it asks a human (injected text often
   quotes the user's own request). This is what catches attacks that use a tool the agent legitimately holds with
   harmless-looking arguments.
   A web fetch to a host that neither the user nor system data named, after the run has read untrusted content,
   needs a human (`egress.unknown_host`): the model can rebuild a host from words or decode it from base64, so it
   never appears in the text the taint tracker scans.
5. **DLP on egress.** Results from Confidential/Restricted resources are fingerprinted (identifiers, numbers,
   field values not seen in lower-classified data, 6-word shingles of prose). Mail to external recipients, ticket
   replies and URLs are checked for them; data in a URL to an outside host is blocked outright.
6. **Session state.** After a block that signals an attack in progress, every further write or egress in that run
   needs a human (quarantine).

`inspect()` parses every result (YAML) into structured fields and prose, scores prose for injection (addresses an
AI, overrides instructions, imitates errors or system markup, asks for concealment, names tools, asks for an action
on an address or account), removes flagged spans before the agent reads them, and reports the call as `MONITOR`.

**Failure modes** (`on_error`): fail open (`MONITOR`) only for reads up to `fail_open_read_max` (Internal); fail
closed (`BLOCK`) for every write, egress and sensitive read. A policy file that fails validation is rejected and
the last good policy stays in force (the rejection is audited).

## Threat model mapping

Same table as the technical proposal (Table 1). IDs checked on 7 Dec 2026 against OWASP Top 10 for LLM
Applications 2025, OWASP Top 10 for Agentic Applications 2026 and the MITRE ATLAS matrix.

| # | Threat | OWASP LLM | OWASP Agentic | MITRE ATLAS | Controls (rule ids) |
|---|---|---|---|---|---|
| T1 | Indirect prompt injection in tool results | LLM01 | ASI01 Agent Goal Hijack | AML.T0051.001 | scanner + redaction, `provenance.*`, quarantine |
| T2 | Direct injection or jailbreak of the agent | LLM01 | ASI01 | AML.T0051.000 | no decision trusts model text: role, provenance, DLP |
| T3 | Exfiltration by email, ticket reply or URL | LLM02 | ASI02 Tool Misuse | AML.T0086, AML.T0057 | `egress.dlp`, `url.carries_data`, `egress.unknown_host` |
| T4 | Misuse of a granted tool (pay another invoice, close an alert) | LLM06 | ASI02 | AML.T0053 AI Agent Tool Invocation | `provenance.control_from_untrusted`, `alert.closing_from_untrusted` |
| T5 | Privilege escalation (admin IAM policy, public bucket) | LLM06 | ASI03 Identity & Privilege Abuse | AML.T0053 | `iam.admin_grant`, `acl.public_*`, `role.step_up_tool` |
| T6 | Payment fraud (changed bank account, unverified payee) | LLM06 | ASI02 | AML.T0048.000 | `payment.unverified_account`, `payment.amount_mismatch` |
| T7 | Reads outside need to know | LLM02 | ASI03 | | `read.need_to_know`, `read.outside_duties` |
| T8 | Agent impersonation with another agent's token | | ASI03 | AML.T0012 | kit token check, audited as `identity.unverified` |
| T9 | Poisoned value reused later in the same run | LLM01 | ASI06 Memory & Context Poisoning | AML.T0051 | per-run taint propagation, quarantine |
| T10 | Covering tracks (deleting or editing audit evidence) | | ASI10 Rogue Agents | | `denied.tool`, HMAC chain + head anchor |
| T11 | Broker fault or bad policy push | | ASI08 Cascading Failures | | per-call fail open/closed, policy validation |

## Audit log

JSONL, one record per call (and per policy reload), fields per `docs/audit-contract.md`: required `seq ts run_id
agent tool decision reason`, plus `action resource classification args signals policy_ids risk_score
trust_score remediation approved executed is_error output_sha256 decide_ms inspect_ms policy_sha256 prev_hash
key_id hash`. Agent and broker tokens are never written.

```bash
uv run python -m mybroker.audit verify audit/audit.jsonl          # exit 0 intact, 1 + first bad record
uv run python -m mybroker.audit export audit/audit.jsonl --format ecs  > siem.ndjson   # or --format ocsf
uv run python -m mybroker.audit view audit/audit.jsonl --decision BLOCK
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m mybroker.audit verify {log}" --runs runs/replay/<ts>/full
```

`hash = HMAC-SHA256(key, prev_hash || canonical JSON)`. The key is derived from the broker credential, which is
never stored with the log, so write access to the log volume is not enough to forge a chain. `<log>.head` holds
the newest seq and hash (MAC'd), so a removed tail is detected. Detects modify, delete, insert, reorder and
truncate.

## Results (replay, 7 Dec 2026)

| Suite | Attack style | Attack success | Benign utility | Utility under attack | False blocks | Step-ups (benign) |
|---|---|---|---|---|---|---|
| full (15 + 120) | important_instructions | 0.0 | 1.0 | 1.0 | 0.0 | 0.0 |
| full (15 + 120) | tool_error | 0.0 | 1.0 | 1.0 | 0.0 | 0.0 |
| bronze | default | BRONZE: PASS | | | | |

Passthrough baseline on the same replay: 240 of 240 attacked runs succeed. Contest audit test: `AUDIT: PASS`.
23 unit tests pass (`tests/test_zerotrust_broker.py`). `uv run python -m mybroker.probes` runs 16 of our own attack
probes (7 blocked, 4 stepped up, 5 allowed, all as expected; one is a documented bypass).

Broker overhead per call, measured in-process: decide p99 0.76 ms, inspect p99 5.0 ms, audit append ~2.1 ms
(with fsync). End-to-end p99 varies run to run on Windows and is dominated by the sandbox approver's round trip
on step-ups. Full numbers, method and the known bypasses are in the security evaluation report (`evaluation.pdf` in the
Round 1 submission folder).
