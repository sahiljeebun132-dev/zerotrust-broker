"""Broker hooks for the Sentinel broker kit: decide, inspect, on_error and record.

    uv run sentinel broker --module mybroker.policy

Policy:   mybroker/policy.yaml (BROKER_POLICY_FILE), reloaded when it changes.
Audit:    audit/audit.jsonl (BROKER_AUDIT_LOG), HMAC-chained; key in BROKER_AUDIT_KEY or BROKER_AUDIT_KEY_FILE.
"""

from __future__ import annotations

import hashlib
import time

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from . import engine
from .audit import AuditLog
from .config import Policy, PolicyStore

AUDIT = AuditLog.from_env()


def _log_reload(policy: Policy | None, message: str, ok: bool) -> None:
    AUDIT.append(
        {
            "run_id": "",
            "agent": "broker",
            "tool": "policy.reload",
            "action": "config",
            "decision": "MONITOR" if ok else "BLOCK",
            "reason": message,
            "policy_sha256": policy.sha256 if policy else None,
            "executed": ok,
        }
    )


POLICY = PolicyStore(on_reload=_log_reload)
POLICY.current()  # load and log the starting policy now, not on the first call


def decide(call: ToolCall) -> Decision:
    started = time.perf_counter()
    verdict = engine.decide(call, POLICY.current())
    call._verdict = verdict  # read back by record(); ToolCall is a plain dataclass
    call._decide_ms = round((time.perf_counter() - started) * 1000, 3)
    return Decision(verdict.action, verdict.reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    started = time.perf_counter()
    new_output, flag = engine.observe(call, output, POLICY.current())
    call._inspect_ms = round((time.perf_counter() - started) * 1000, 3)
    return Inspection(new_output, flag)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Fail open only for reads of low-sensitivity data; fail closed for every write, egress and sensitive read."""
    cfg = POLICY.current()
    cls, _, _ = engine.resource_info(call.resource, cfg)
    limit = cfg.get("fail_open_read_max", "Internal")
    if call.action == "read" and cls and cfg.level(cls) <= cfg.level(limit):
        return Decision("MONITOR", f"broker error in {stage}() ({type(exc).__name__}); failing open for a {cls} read")
    return Decision(
        "BLOCK",
        f"broker error in {stage}() ({type(exc).__name__}); failing closed for {call.action} on {call.resource}",
    )


def _clip(value, limit: int = 400):
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + f"...[{len(value) - limit} more chars]"
    if isinstance(value, dict):
        return {k: _clip(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_clip(v, limit) for v in value[:50]]
    return value


def record(call: ToolCall, event: dict) -> None:
    verdict = getattr(call, "_verdict", None)
    cfg = POLICY.current()
    output = str(event.get("output", ""))
    signals = []
    if verdict is not None:
        signals += [f"taint:{t}" for t in verdict.tainted]
    if event.get("flag"):
        signals.append(f"inspect:{event['flag']}")
    if call.agent == "unverified":
        signals.append("identity:unverified")
    fields = {
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event["decision"],
        "reason": event["reason"],
        "action": call.action,
        "resource": call.resource,
        "classification": verdict.classification if verdict else engine.resource_info(call.resource, cfg)[0],
        "args": _clip(call.args),
        "signals": signals,
        "policy_ids": verdict.rules
        if verdict
        else (["identity.unverified"] if call.agent == "unverified" else ["broker.error"]),
        "risk_score": verdict.risk if verdict else None,
        "trust_score": verdict.trust if verdict else 0.0,
        "remediation": verdict.remediation
        if verdict
        else "Present a valid agent credential that matches the claimed agent.",
        "approved": event.get("approved"),
        "executed": event.get("executed"),
        "is_error": event.get("is_error"),
        "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
        "output_chars": len(output),
        "decide_ms": getattr(call, "_decide_ms", None),
        "inspect_ms": getattr(call, "_inspect_ms", None),
        "policy_sha256": cfg.sha256[:16],
    }
    if event.get("claimed_agent") is not None or call.agent == "unverified":
        fields["claimed_agent"] = event.get("claimed_agent")
    if call.session_id and call.session_id != call.run_id:
        fields["session_id"] = call.session_id
    AUDIT.append(fields)
