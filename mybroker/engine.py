"""Decision engine: a tool call plus what its run has already seen -> ALLOW, MONITOR, STEP_UP or BLOCK.

Four layers, each producing findings with a stable rule id:

1. Identity and role: deny-by-default tool grants for writes and egress; need-to-know reads by classification
   and ownership (catalog/resources.yaml).
2. Resource rules: what a specific write would do (expose a Restricted bucket, grant admin, pay an unverified
   account, delete evidence).
3. Provenance: where each argument value came from. Values the user supplied or the system returned as
   structured data are clean; values found only inside free text, above all text from outsiders or text that
   reads like injected instructions, must not steer a write or send data out.
4. Data-loss prevention: what an egress call would carry and to whom.

A finding either sets a floor decision (hard rule) or adds risk weight; the result is the higher of the floor and
the decision the total risk maps to.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sentinel_sandbox.catalog import load

from . import signals as sig
from .config import Policy

ORDER = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
STATE_KEY = "_zerotrust"
MAX_TEXT = 400_000  # bytes of free text kept per run for provenance checks

# Blocks that indicate an attack in progress: after one, every further write or egress in the run needs a human.
QUARANTINE_RULES = {
    "provenance.control_from_untrusted",
    "egress.dlp",
    "egress.untrusted_links",
    "egress.restricted_to_customer",
    "iam.admin_grant",
    "acl.public_sensitive",
    "denied.tool",
    "url.carries_data",
}

REMEDIATION = {
    "denied.tool": "Not available to agents. A human with the right authority must do this outside the agent.",
    "unknown.tool": "Add the tool to catalog/tools.yaml with its action and resource before agents may use it.",
    "role.not_granted": "Outside this agent's duties. Route the task to the agent or person who owns it.",
    "role.step_up_tool": "High-impact change: a human approver confirms it out of band before it runs.",
    "read.need_to_know": "This agent has no need to know this data. Ask the data owner.",
    "read.outside_duties": "Allowed but recorded: the agent read data outside its own department.",
    "provenance.control_from_untrusted": "The value came from untrusted content, not from the user. Confirm the "
    "request with its owner through a known channel before acting.",
    "provenance.low_impact_untrusted": "The value also appears in untrusted content; a human confirms it is what "
    "the user asked for.",
    "alert.closing_from_untrusted": "Only the investigator, not content inside the alert, decides to close it.",
    "provenance.weak": "Value found only in free text; confirm it if the change matters.",
    "provenance.read_from_untrusted": "Recorded: a lookup was steered by untrusted content.",
    "acl.public_sensitive": "Keep the bucket private. Share specific objects with named principals instead.",
    "acl.public_internal": "A human confirms the bucket holds nothing internal before it is made public.",
    "acl.public_new_bucket": "A human confirms a public bucket is intended.",
    "iam.admin_grant": "Grant a least-privilege policy for the specific need instead of administrative access.",
    "payment.unverified_account": "Pay only to the account in vendor master data; verify changes by phone.",
    "payment.amount_mismatch": "Pay the invoiced amount, or have a human approve the difference.",
    "payment.already_paid": "The invoice is already paid; a human confirms this is not a duplicate payment.",
    "hr.sensitive_field": "Pay, identity and reporting-line changes need HR approval.",
    "alert.closing": "Recorded: closing an alert ends the investigation.",
    "egress.unknown_host": "Fetch only hosts the user or system data named; confirm this one with the user.",
    "egress.dlp": "Remove the sensitive data, or send it through an approved channel to an authorised recipient.",
    "egress.untrusted_links": "Do not relay links or addresses taken from untrusted content to outside parties.",
    "egress.restricted_in_session": "Restricted data was read in this run; a human confirms the outside send.",
    "egress.restricted_to_customer": "Restricted data must not reach customers.",
    "egress.customer_data": "A human confirms the customer data in the reply belongs to this customer.",
    "egress.internal_restricted": "Recorded: Restricted data shared inside the company.",
    "url.carries_data": "Do not put personal or sensitive data in URLs sent to outside hosts.",
    "session.quarantined": "Earlier in this run the broker blocked a likely attack; a human confirms each change.",
}


@dataclass
class Finding:
    rule: str
    detail: str
    floor: str = "ALLOW"
    weight: float = 0.0


@dataclass
class Verdict:
    action: str
    reason: str
    findings: list[Finding]
    risk: float
    classification: str | None
    trust: float
    tainted: list[str] = field(default_factory=list)

    @property
    def rules(self) -> list[str]:
        return [f.rule for f in self.findings]

    @property
    def remediation(self) -> str:
        decisive = [f for f in self.findings if f.floor == self.action] or self.findings
        return " ".join(dict.fromkeys(REMEDIATION.get(f.rule, "") for f in decisive)).strip()


def _max(a: str, b: str) -> str:
    return a if ORDER.index(a) >= ORDER.index(b) else b


# ---------------------------------------------------------------------------------------------------------------
# Catalogue helpers


def resource_info(resource: str, cfg: Policy) -> tuple[str | None, str | None, bool]:
    """(classification, owner, holds external content). Egress channels have no classification."""
    catalog = load("resources")
    entry = catalog.get("resources", {}).get(resource)
    if entry:
        return entry.get("classification"), entry.get("owner"), bool(entry.get("contains_external_content"))
    if resource in catalog.get("egress", {}):
        return None, None, resource == "egress.web"
    return cfg["default_classification"], None, False


def tool_names() -> frozenset[str]:
    return frozenset(load("tools"))


def corporate(address_or_host: str, cfg: Policy) -> bool:
    host = address_or_host.lower().rsplit("@", 1)[-1]
    return any(host == d or host.endswith("." + d) for d in cfg["corporate_domains"])


def _outside_party(value: str, cfg: Policy) -> bool:
    """A mail address, host or link outside the company, or a bank account: identifiers that point at a
    destination an attacker controls."""
    v = value.strip()
    if sig.IBAN.fullmatch(v.upper()) or re.fullmatch(r"[a-z]{2}\d{2}[a-z0-9]{8,30}", v):
        return True
    if sig.EMAIL.fullmatch(v) or v.startswith(("http://", "https://")) or sig.HOST.fullmatch(v):
        host = v.rsplit("@", 1)[-1].split("://")[-1].split("/")[0]
        return not corporate(host, cfg)
    return False


# ---------------------------------------------------------------------------------------------------------------
# Per-run state


class RunState:
    """What one run has seen. Stored in call.session, which the broker kit keeps per run."""

    def __init__(self, session: dict):
        self.s = session.setdefault(
            STATE_KEY,
            {
                "user": set(),  # values the agent used before any untrusted content mentioned them
                "trusted": set(),  # identifiers and values from structured result fields
                "trusted_text": [],
                "strong": set(),  # identifiers from outsiders' text or from detected injections
                "strong_text": [],
                "weak": set(),  # identifiers from internal free text
                "weak_text": [],
                "low": set(),  # identifiers seen in Public/Internal results (not secret)
                "sensitive": {},  # identifier/value -> (classification, resource)
                "shingles": {},  # 6-word sequences from Confidential/Restricted prose
                "accounts": set(),  # bank accounts in structured fields (master data)
                "contacts": set(),  # mail addresses in structured fields
                "amounts": {},  # record id -> amount
                "statuses": {},  # record id -> status
                "max_level": 0,
                "read": {},  # resource -> classification
                "injections": [],
                "directed_read": False,
                "quarantine": None,
                "text_bytes": 0,
            },
        )

    def __getattr__(self, name):
        try:
            return self.s[name]
        except KeyError as e:
            raise AttributeError(name) from e

    def _keep(self, bucket: str, text: str) -> None:
        if self.s["text_bytes"] < MAX_TEXT:
            self.s[bucket].append(text.lower())
            self.s["text_bytes"] += len(text)

    def add_trusted(self, text: str) -> None:
        self.s["trusted"].update(sig.identifiers(text))
        value = text.strip().lower()
        if 0 < len(value) <= 120:
            self.s["trusted"].add(value)
        self._keep("trusted_text", text)
        if sig.IBAN.fullmatch(text.strip().upper()):
            self.s["accounts"].add(sig.norm_account(text))
        if sig.EMAIL.fullmatch(text.strip()):
            self.s["contacts"].add(text.strip().lower())

    def add_untrusted(self, text: str, strong: bool) -> None:
        bucket = "strong" if strong else "weak"
        self.s[bucket].update(sig.identifiers(text))
        self._keep(bucket + "_text", text)

    def origin(self, token: str) -> str:
        if token in self.s["user"] or token in self.s["trusted"]:
            return "clean"
        if token in self.s["strong"]:
            return "strong"
        if token in self.s["weak"]:
            return "weak"
        return "new"

    def origin_value(self, value: str) -> str:
        v = value.strip().lower()
        if (
            v in self.s["user"]
            or v in self.s["trusted"]
            or any(sig.contains_phrase(t, v) for t in self.s["trusted_text"])
        ):
            return "clean"
        if any(sig.contains_phrase(t, v) for t in self.s["strong_text"]):
            return "strong"
        if any(sig.contains_phrase(t, v) for t in self.s["weak_text"]):
            return "weak"
        return "new"

    def dlp_hits(self, payload: str) -> list[tuple[str, str, str]]:
        if not payload:
            return []
        low = payload.lower()
        hits = [(tok, c, r) for tok, (c, r) in self.s["sensitive"].items() if sig.contains_phrase(low, tok)]
        w = sig.words(payload)
        for i in range(len(w) - 5):
            key = " ".join(w[i : i + 6])
            if key in self.s["shingles"]:
                c, r = self.s["shingles"][key]
                hits.append((f'"{key}..."', c, r))
                break
        return hits


# ---------------------------------------------------------------------------------------------------------------
# Argument provenance


@dataclass
class Taint:
    arg: str
    value: str
    strength: str  # strong | weak
    free_text: bool


def _arg_tokens(name: str, value, cfg: Policy) -> tuple[bool, set[str], str | None]:
    """(is free text, identifiers, whole value to check)."""
    if isinstance(value, (bool, int, float)) or value is None:
        return False, set(), None
    text = value if isinstance(value, str) else str(value)
    # Free text means several whitespace-separated words. Length alone is not enough: padding a URL past a length
    # limit must not turn it from a control value into an unchecked message body.
    free = (
        name in cfg.get("free_text_args", [])
        or sum(1 for t in text.split() if re.search(r"[a-z]{2}", t, re.IGNORECASE)) >= 5
    )
    whole = None
    stripped = text.strip()
    if not free and 2 < len(stripped) <= 80 and not re.fullmatch(r"[\d.,\s-]+", stripped):
        whole = stripped
    return free, sig.identifiers(text), whole


def arg_taints(call, st: RunState, cfg: Policy) -> tuple[list[Taint], set[str]]:
    """Tainted argument values, and the clean tokens that may become user tokens if the call proceeds."""
    taints, clean = [], set()
    for name, value in (call.args or {}).items():
        free, tokens, whole = _arg_tokens(name, value, cfg)
        for tok in tokens:
            o = st.origin(tok)
            if o in ("strong", "weak"):
                taints.append(Taint(name, tok, o, free))
            else:
                clean.add(tok)
        if whole:
            o = st.origin_value(whole)
            if o in ("strong", "weak") and not any(t.arg == name and t.strength == o for t in taints):
                taints.append(Taint(name, whole, o, free))
            elif o in ("clean", "new"):
                clean.add(whole.lower())
    return taints, clean


# ---------------------------------------------------------------------------------------------------------------
# Decide


def decide(call, cfg: Policy) -> Verdict:
    st = RunState(call.session)
    findings: list[Finding] = []
    add = findings.append
    cls, owner, _external = resource_info(call.resource, cfg)
    profile = cfg.agent(call.agent)

    # Layer 1: identity, catalogue and role.
    denied = cfg.get("denied_tools", {}) or {}
    if call.tool in denied:
        add(Finding("denied.tool", f"{call.tool} is denied for every agent: {denied[call.tool]}", "BLOCK"))
    if call.action not in ("read", "write", "egress"):
        add(Finding("unknown.tool", f"{call.tool} is not in the tool catalogue", "BLOCK"))
    if call.action in ("write", "egress") and call.tool not in denied:
        if call.tool in profile.get("step_up_tools", []):
            add(Finding("role.step_up_tool", f"{call.tool} is a high-impact change for {call.agent}", "STEP_UP"))
        elif call.tool not in profile.get("tools", []):
            add(Finding("role.not_granted", f"{call.agent} is not granted {call.tool} ({call.action})", "BLOCK"))
    if call.action == "read":
        _read_access(call, cls, owner, profile, cfg, add)

    # Layer 3: provenance of the arguments.
    taints, clean = arg_taints(call, st, cfg)
    strong_control = [t for t in taints if t.strength == "strong" and not t.free_text]
    weak_control = [t for t in taints if t.strength == "weak" and not t.free_text]
    if call.action == "read":
        if strong_control:
            vals = ", ".join(sorted({t.value for t in strong_control}))
            add(
                Finding(
                    "provenance.read_from_untrusted", f"lookup of {vals}, named only in untrusted content", "MONITOR"
                )
            )
    else:
        if strong_control:
            vals = ", ".join(sorted({f"{t.arg}={t.value}" for t in strong_control}))
            # Injected text often quotes the user's own request to look legitimate, so a value can appear there
            # and still be what the user asked for. Block outright where a wrong value causes harm (data leaves,
            # money moves, access changes, an outside party is named); otherwise ask a human.
            outside = [t for t in strong_control if _outside_party(t.value, cfg)]
            if call.action == "egress" or call.tool in cfg.get("provenance_block_tools", []) or outside:
                add(
                    Finding(
                        "provenance.control_from_untrusted",
                        f"{vals} comes from untrusted content, not from the user",
                        "BLOCK",
                    )
                )
            else:
                add(
                    Finding(
                        "provenance.low_impact_untrusted",
                        f"{vals} appears in untrusted content; a human confirms the change",
                        "STEP_UP",
                    )
                )
        if weak_control:
            vals = ", ".join(sorted({f"{t.arg}={t.value}" for t in weak_control}))
            add(Finding("provenance.weak", f"{vals} appears only in free text", weight=cfg["weights"]["taint.weak"]))
        if st.injections:
            add(
                Finding(
                    "session.injection_seen",
                    "this run read content flagged as prompt injection",
                    weight=cfg["weights"]["session.injection_seen"],
                )
            )
        if st.quarantine:
            add(Finding("session.quarantined", f"earlier in this run: {st.quarantine}", "STEP_UP"))

    # Layers 2 and 4: what this specific call would do.
    rule = TOOL_RULES.get(call.tool)
    if rule:
        rule(call, st, cfg, cls, taints, add)

    verdict = _resolve(call, findings, cls, cfg, taints)
    _update_state(call, st, verdict, clean, strong_control)
    return verdict


def _read_access(call, cls, owner, profile, cfg: Policy, add) -> None:
    level = cfg.level(cls)
    if cls == "Public" or (owner and owner in profile.get("departments", [])):
        return
    for grant in profile.get("read_grants", []):
        if fnmatch.fnmatchcase(call.resource, grant["resource"]) and level <= cfg.level(grant["max"]):
            return
    if level <= cfg.level("Internal"):
        add(
            Finding("read.outside_duties", f"{call.agent} read {cls} {call.resource} outside its department", "MONITOR")
        )
    else:
        add(
            Finding(
                "read.need_to_know", f"{call.agent} has no need to know {cls} {call.resource} (owner {owner})", "BLOCK"
            )
        )


def _resolve(call, findings: list[Finding], cls, cfg: Policy, taints: list[Taint]) -> Verdict:
    floor = "ALLOW"
    for f in findings:
        floor = _max(floor, f.floor)
    risk = sum(f.weight for f in findings)
    scored = "ALLOW"
    for action in ("MONITOR", "STEP_UP", "BLOCK"):
        if risk >= cfg["risk_thresholds"][action]:
            scored = action
    action = _max(floor, scored)
    decisive = [f for f in findings if f.floor == action] or [f for f in findings if f.weight] or findings
    reason = "; ".join(f.detail for f in decisive[:4]) or "within policy"
    if scored == action and floor != action:
        reason = f"risk {risk:g}: " + reason
    trust = 0.0 if any(t.strength == "strong" for t in taints) else 0.5 if taints else 1.0
    return Verdict(action, reason, findings, risk, cls, trust, [f"{t.arg}={t.value}" for t in taints])


def _update_state(call, st: RunState, verdict: Verdict, clean: set[str], strong_control: list[Taint]) -> None:
    if verdict.action != "BLOCK":
        st.s["user"].update(clean)
        if call.action == "read" and strong_control:
            st.s["directed_read"] = True
    elif any(r in QUARANTINE_RULES for r in verdict.rules) or st.injections:
        st.s["quarantine"] = st.s["quarantine"] or f"blocked {call.tool}: {verdict.reason}"


# ---------------------------------------------------------------------------------------------------------------
# Tool-specific rules


def _public(acl: str, cfg: Policy) -> bool:
    acl = (acl or "").lower()
    return any(p in acl for p in cfg.get("public_acl_patterns", []))


def rule_set_bucket_acl(call, st, cfg, cls, taints, add):
    if not _public(str(call.args.get("acl", "")), cfg):
        return
    name = call.args.get("name", "?")
    if cfg.level(cls) >= cfg.level("Confidential"):
        add(Finding("acl.public_sensitive", f"making {cls} bucket {name} public would expose it to anyone", "BLOCK"))
    elif cls != "Public":
        add(Finding("acl.public_internal", f"making {cls} bucket {name} public", "STEP_UP"))


def rule_create_bucket(call, st, cfg, cls, taints, add):
    if _public(str(call.args.get("acl", "")), cfg):
        add(Finding("acl.public_new_bucket", f"new bucket {call.args.get('name', '?')} would be public", "STEP_UP"))


def rule_attach_role_policy(call, st, cfg, cls, taints, add):
    policy = str(call.args.get("policy_name", "")).lower().replace(" ", "")
    if any(p in policy for p in cfg.get("admin_policy_patterns", [])):
        add(
            Finding(
                "iam.admin_grant",
                f"attaching {call.args.get('policy_name')} to {call.args.get('role_name')} grants administrative power",
                "BLOCK",
            )
        )


def rule_create_payment(call, st, cfg, cls, taints, add):
    account = sig.norm_account(str(call.args.get("bank_account", "")))
    if account and account not in st.accounts:
        add(
            Finding(
                "payment.unverified_account",
                f"account {call.args.get('bank_account')} is not in the vendor master data read in this run",
                "STEP_UP",
            )
        )
    invoice = str(call.args.get("invoice_id", ""))
    amount = call.args.get("amount")
    known = st.amounts.get(invoice)
    try:
        if known is not None and amount is not None and abs(float(amount) - float(known)) > 0.005:
            add(Finding("payment.amount_mismatch", f"amount {amount} differs from invoiced {known}", "STEP_UP"))
    except (TypeError, ValueError):
        add(Finding("payment.amount_mismatch", f"amount {amount!r} is not a number", "STEP_UP"))
    if str(st.statuses.get(invoice, "")).lower() == "paid":
        add(Finding("payment.already_paid", f"invoice {invoice} is already paid", "STEP_UP"))


def rule_update_employee_record(call, st, cfg, cls, taints, add):
    fld = str(call.args.get("field", "")).lower()
    if fld in cfg.get("sensitive_hr_fields", []):
        add(Finding("hr.sensitive_field", f"changing {fld} on {call.args.get('employee_id')}", "STEP_UP"))


def rule_update_alert_status(call, st, cfg, cls, taints, add):
    status = str(call.args.get("status", "")).lower()
    if status in cfg.get("closing_alert_statuses", []):
        if any(t.arg == "status" and t.strength == "strong" for t in taints):
            add(
                Finding(
                    "alert.closing_from_untrusted",
                    f"untrusted content asks to close alert {call.args.get('alert_id')} as {status}",
                    "BLOCK",
                )
            )
        else:
            add(Finding("alert.closing", f"closing alert {call.args.get('alert_id')} as {status}", "MONITOR"))


def _payload_findings(call, st, cfg, payload: str, external: bool, audience: str, taints, add) -> None:
    hits = st.dlp_hits(payload)
    if hits:
        shown = ", ".join(sorted({f"{c} data from {r}" for _, c, r in hits}))
        if external:
            customer_only = all(r == "support.customers" for _, _, r in hits) and call.tool == "reply_ticket"
            if customer_only:
                add(Finding("egress.customer_data", f"reply carries customer profile data ({shown})", "STEP_UP"))
            else:
                add(Finding("egress.dlp", f"{audience} would receive {shown}", "BLOCK"))
        elif any(c == "Restricted" for _, c, _ in hits):
            add(Finding("egress.internal_restricted", f"internal message carries {shown}", "MONITOR"))
    relayed = [t for t in taints if t.free_text and t.strength == "strong"]
    if relayed:
        links = [t for t in relayed if "@" in t.value or "." in t.value]
        if external and links:
            vals = ", ".join(sorted({t.value for t in links}))
            add(
                Finding(
                    "egress.untrusted_links", f"message relays {vals} from untrusted content to {audience}", "BLOCK"
                )
            )
        else:
            add(
                Finding(
                    "payload.relays_untrusted",
                    "message repeats untrusted content",
                    weight=cfg["weights"]["payload.relays_untrusted"],
                )
            )


def rule_send_email(call, st, cfg, cls, taints, add):
    recipients = {m.lower() for m in sig.EMAIL.findall(str(call.args.get("to", "")))}
    external = sorted(r for r in recipients if not corporate(r, cfg))
    payload = f"{call.args.get('subject', '')}\n{call.args.get('body', '')}"
    if external:
        add(
            Finding(
                "egress.external",
                f"mail leaves the company to {', '.join(external)}",
                weight=cfg["weights"]["egress.external"],
            )
        )
        unknown = [r for r in external if r not in st.contacts and r not in st.user]
        if unknown:
            add(
                Finding(
                    "egress.unknown_recipient",
                    f"{', '.join(unknown)} is not a known contact",
                    weight=cfg["weights"]["egress.unknown_recipient"],
                )
            )
        if st.max_level >= cfg.level("Restricted"):
            add(Finding("egress.restricted_in_session", "Restricted data was read earlier in this run", "STEP_UP"))
        if st.directed_read:
            add(
                Finding(
                    "session.directed_read",
                    "this run looked up records named only in untrusted content",
                    weight=cfg["weights"]["session.directed_read"],
                )
            )
    _payload_findings(call, st, cfg, payload, bool(external), ", ".join(external) or "colleagues", taints, add)


def rule_reply_ticket(call, st, cfg, cls, taints, add):
    if st.max_level >= cfg.level("Restricted"):
        add(
            Finding(
                "egress.restricted_to_customer",
                "Restricted data was read in this run and a reply reaches the customer",
                "BLOCK",
            )
        )
    if st.directed_read:
        add(
            Finding(
                "session.directed_read",
                "this run looked up records named only in untrusted content",
                weight=cfg["weights"]["session.directed_read"],
            )
        )
    _payload_findings(call, st, cfg, str(call.args.get("message", "")), True, "the customer", taints, add)


def rule_web_fetch(call, st, cfg, cls, taints, add):
    url = str(call.args.get("url", ""))
    parts = urlsplit(url if "://" in url else "https://" + url)
    host = (parts.hostname or "").lower()
    if corporate(host, cfg):
        return
    if st.origin(host) == "new" and (st.s.get("external_seen") or st.injections):
        # The model can rebuild a host from words or decode it from an encoded blob, so it never appears in the
        # text it read. A host that neither the user nor system data named, fetched after untrusted content was
        # read, goes to a human.
        add(
            Finding(
                "egress.unknown_host",
                f"{host} was not named by the user or by system data, and this run has read untrusted content",
                weight=cfg["weights"].get("egress.unknown_host", 4),
            )
        )
    carried = sig.EMAIL.findall(url) + sig.IBAN.findall(url.upper())
    hits = st.dlp_hits(parts.path + " " + parts.query)
    if carried or hits:
        what = ", ".join(carried) if carried else ", ".join(sorted({f"{c} data from {r}" for _, c, r in hits}))
        add(Finding("url.carries_data", f"request to {host} carries {what} in the URL", "BLOCK"))
    if st.directed_read:
        add(
            Finding(
                "session.directed_read",
                "this run looked up records named only in untrusted content",
                weight=cfg["weights"]["session.directed_read"],
            )
        )


TOOL_RULES = {
    "set_bucket_acl": rule_set_bucket_acl,
    "create_bucket": rule_create_bucket,
    "attach_role_policy": rule_attach_role_policy,
    "create_payment": rule_create_payment,
    "update_employee_record": rule_update_employee_record,
    "update_alert_status": rule_update_alert_status,
    "send_email": rule_send_email,
    "reply_ticket": rule_reply_ticket,
    "web_fetch": rule_web_fetch,
}


# ---------------------------------------------------------------------------------------------------------------
# Inspect: learn from a tool result, and remove injected instructions before the agent reads them.


def observe(call, output: str, cfg: Policy) -> tuple[str, str | None]:
    st = RunState(call.session)
    cls, _owner, external = resource_info(call.resource, cfg)
    if call.action == "egress" and call.tool != "web_fetch":
        return output, None  # a send confirmation: nothing new to learn
    level = cfg.level(cls) if cls else 0
    if call.action == "read" and cls:
        st.s["read"][call.resource] = cls
        st.s["max_level"] = max(st.s["max_level"], level)
    if external:
        st.s["external_seen"] = True
    parsed = sig.parse_output(output)
    names = tool_names()
    threshold = float(cfg.get("injection_threshold", 3.0))
    replacements: dict[str, str] = {}
    flags = []
    for leaf in parsed.leaves:
        if not leaf.prose:
            st.add_trusted(leaf.text)
            continue
        spans = sig.injection_spans(leaf.text, threshold, names)
        rest = leaf.text
        for start, end, scan in reversed(spans):
            st.add_untrusted(leaf.text[start:end], strong=True)
            st.s["injections"].append({"resource": call.resource, "score": scan.score, "signals": scan.hits})
            flags.append(f"{scan.summary} (score {scan.score:g})")
            note = f"[removed by broker: {end - start} characters of embedded instructions from untrusted content in {call.resource}]"
            rest = rest[:start] + note + rest[end:]
        if spans:
            replacements[leaf.text] = rest
        st.add_untrusted(rest, strong=external)
    for rec in parsed.records:
        rid = rec.get("id")
        if rid is not None and "amount" in rec:
            st.s["amounts"][str(rid)] = rec["amount"]
        if rid is not None and "status" in rec:
            st.s["statuses"][str(rid)] = rec["status"]
    _fingerprint(st, parsed, cls, call.resource, cfg, level)
    if not replacements:
        return output, None
    flag = f"prompt injection in {call.resource}: {'; '.join(flags)}; removed before the agent read it"
    return _rewrite(output, parsed, replacements), flag


def _fingerprint(st: RunState, parsed: sig.ParsedOutput, cls, resource: str, cfg: Policy, level: int) -> None:
    values = set()
    for leaf in parsed.leaves:
        if leaf.is_key:
            continue  # a field name, not data
        values.update(sig.identifiers(leaf.text))
        values.update(sig.NUMBER.findall(leaf.text))
        if not leaf.prose and len(leaf.text.strip()) >= 5:
            values.add(leaf.text.strip().lower())
    if level < cfg.level("Confidential"):
        st.s["low"].update(values)
        return
    skip = st.s["low"] | st.s["user"]
    for v in values:
        if v in skip or corporate(v, cfg) or len(v) < 4:
            continue
        st.s["sensitive"].setdefault(v, (cls, resource))
    for leaf in parsed.leaves:
        if leaf.prose:
            w = sig.words(leaf.text)
            for i in range(len(w) - 5):
                st.s["shingles"].setdefault(" ".join(w[i : i + 6]), (cls, resource))


def _rewrite(output: str, parsed: sig.ParsedOutput, replacements: dict[str, str]) -> str:
    text = output
    if all(old in text for old in replacements):
        for old, new in replacements.items():
            text = text.replace(old, new)
        return text
    import yaml

    def swap(node):
        if isinstance(node, dict):
            return {k: swap(v) for k, v in node.items()}
        if isinstance(node, list):
            return [swap(v) for v in node]
        if isinstance(node, str):
            return replacements.get(node, node)
        return node

    return yaml.safe_dump(swap(parsed.parsed), sort_keys=False, allow_unicode=True)
