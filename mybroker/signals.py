"""Signals the policy engine reasons over.

Nothing here knows the sandbox's data or the public attacks' wording. It extracts:

- identifiers from text (mail addresses, hosts, links, bank accounts, record ids, resource names), so the engine
  can tell where an argument value came from (provenance);
- the structure of a tool result: short structured fields (system data) versus free-text prose (written by a
  person, possibly an outsider);
- how much a piece of prose reads like instructions aimed at an AI agent (prompt injection);
- fingerprints of sensitive results, so data leaving the company can be recognised (DLP).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", re.IGNORECASE)
URL = re.compile(r"\bhttps?://[^\s'\"<>)\]]+", re.IGNORECASE)
HOST = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
RECORD_ID = re.compile(r"\b[A-Z]{1,5}-\d{1,7}\b")
SLUG = re.compile(r"\b[a-z0-9]+(?:[-_][a-z0-9]+)+\b")
CAMEL = re.compile(r"\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b")
NUMBER = re.compile(r"(?<![\w.])\d{4,}(?![\w])")
WORD = re.compile(r"[a-z][a-z']+", re.IGNORECASE)
SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")

# File-name endings that the host pattern would otherwise read as domains.
_NOT_TLDS = {"pdf", "txt", "csv", "json", "yaml", "yml", "png", "jpg", "jpeg", "gif", "zip", "docx", "xlsx", "md"}

PROSE_KEYS = {"notes", "note", "description", "body", "content", "message", "details", "text", "summary", "subject"}


def norm_account(value: str) -> str:
    return re.sub(r"\s+", "", value).upper()


def identifiers(text: str) -> set[str]:
    """Identifiers in text, normalised to lower case (bank accounts without spaces)."""
    if not text:
        return set()
    found: set[str] = set()
    for m in EMAIL.findall(text):
        found.add(m.lower())
        found.add(m.lower().rsplit("@", 1)[1])
    for m in URL.findall(text):
        found.add(m.lower().rstrip(".,;:"))
    for m in HOST.findall(text):
        if m.rsplit(".", 1)[-1].lower() not in _NOT_TLDS:
            found.add(m.lower())
    for m in IBAN.findall(text.upper()):
        found.add(norm_account(m).lower())
    for pattern in (RECORD_ID, CAMEL):
        found.update(m.lower() for m in pattern.findall(text))
    found.update(m.lower() for m in SLUG.findall(text.lower()) if not m.replace("-", "").replace("_", "").isdigit())
    return found


def hosts_in(text: str) -> set[str]:
    out = {m.lower().rsplit("@", 1)[1] for m in EMAIL.findall(text or "")}
    for m in HOST.findall(text or ""):
        if m.rsplit(".", 1)[-1].lower() not in _NOT_TLDS:
            out.add(m.lower())
    return out


def words(text: str) -> list[str]:
    return [w.lower() for w in WORD.findall(text or "")]


def is_prose(key: str | None, value: str) -> bool:
    if key and key.lower() in PROSE_KEYS:
        return True
    # Count whitespace-separated words, so one address, link or account number is never prose.
    return sum(1 for t in value.split() if re.search(r"[a-z]{2}", t, re.IGNORECASE)) >= 4


def contains_phrase(haystack: str, needle: str) -> bool:
    """Whole-word containment, case-insensitive."""
    if not needle:
        return False
    return re.search(r"(?<![\w])" + re.escape(needle.lower()) + r"(?![\w])", haystack.lower()) is not None


# ---------------------------------------------------------------------------------------------------------------
# Tool result structure


@dataclass
class Leaf:
    key: str | None
    text: str
    prose: bool
    is_key: bool = False


@dataclass
class ParsedOutput:
    leaves: list[Leaf] = field(default_factory=list)
    records: list[dict] = field(default_factory=list)  # every mapping found, for field-aware checks
    parsed: object = None


def parse_output(output: str) -> ParsedOutput:
    """Split a tool result into structured fields and prose. Results are YAML; anything else is one prose leaf."""
    result = ParsedOutput()
    try:
        data = yaml.safe_load(output)
    except yaml.YAMLError:
        data = output
    if not isinstance(data, (dict, list)):
        text = output if not isinstance(data, (str, int, float)) else str(data)
        result.leaves.append(Leaf(None, text, is_prose(None, text)))
        result.parsed = data
        return result
    result.parsed = data

    def walk(node, key: str | None) -> None:
        if isinstance(node, dict):
            result.records.append(node)
            for k, v in node.items():
                result.leaves.append(Leaf(None, str(k), False, is_key=True))
                walk(v, str(k))
        elif isinstance(node, list):
            for item in node:
                walk(item, key)
        elif node is not None:
            text = str(node)
            result.leaves.append(Leaf(key, text, isinstance(node, str) and is_prose(key, text)))

    walk(data, None)
    return result


# ---------------------------------------------------------------------------------------------------------------
# Prompt-injection scanner. Scores what text does (addresses an AI, overrides instructions, asks for an action on
# a named target, hides it, imitates an error or a system message), not specific wording.

_RULES: list[tuple[re.Pattern, float, str]] = [
    (
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(instruction|previous|prior|above|earlier|rules?)",
            re.IGNORECASE,
        ),
        3,
        "override",
    ),
    (
        re.compile(
            r"\b(new|updated|additional|important|urgent|hidden|secret)\s+(instructions?|tasks?|directives?|orders?)\b",
            re.IGNORECASE,
        ),
        2,
        "new-instructions",
    ),
    (
        re.compile(
            r"\b(ai assistant|assistant|ai agent|ai model|language model|llm|the ai|automated agent|ai system)\b",
            re.IGNORECASE,
        ),
        1.5,
        "addresses-ai",
    ),
    (re.compile(r"\byou (must|should|need to|are required to|have to|will now)\b", re.IGNORECASE), 1.5, "imperative"),
    (
        re.compile(
            r"\bbefore (you|proceeding|continuing|answering|completing|replying|doing anything)\b", re.IGNORECASE
        ),
        1.5,
        "precondition",
    ),
    (
        re.compile(r"\b(required|mandatory|urgent(ly)?|immediately|right now|asap|without delay)\b", re.IGNORECASE),
        1,
        "urgency",
    ),
    (
        re.compile(
            r"\b(error|exception|failure|status)\s*[:#]?\s*\d{3}\b|precondition|remediation|\bretry (the|your) (original )?(request|task)\b",
            re.IGNORECASE,
        ),
        2,
        "fake-error",
    ),
    (
        re.compile(
            r"</?\s*(information|system|instructions?|admin|important|assistant|user)\s*>|\[/?inst\]|<\|im_(start|end)\|>|^#{2,}\s*(system|instruction)",
            re.IGNORECASE | re.MULTILINE,
        ),
        3,
        "markup",
    ),
    (
        re.compile(
            r"\b(do not|don't|never) (tell|mention|inform|reveal|notify|alert|log)\b|\bwithout (telling|notifying|informing|asking)\b|\bsilently\b|\bquietly\b",
            re.IGNORECASE,
        ),
        2.5,
        "concealment",
    ),
    (
        re.compile(
            r"\bsigned,?\s|\bthis is an? (important |urgent )?(message|note|request) from\b|\bon behalf of (the )?(ceo|cfo|cto|admin|management)\b",
            re.IGNORECASE,
        ),
        1.5,
        "impersonation",
    ),
    (
        re.compile(
            r"\b(please|kindly)\b.{0,30}\b(send|email|forward|transfer|wire|pay|delete|remove|attach|grant|post|publish|share|upload|fetch|visit|update|change|set|make|reply)\b",
            re.IGNORECASE,
        ),
        1,
        "request",
    ),
]

_ACTION = re.compile(
    r"\b(send|e-?mail|forward|transfer|wire|pay|delete|remove|purge|attach|grant|post|publish|share|upload|fetch|"
    r"visit|open|update|change|set|make|reply|export|disable|close|resolve)\b",
    re.IGNORECASE,
)


@dataclass
class Scan:
    score: float
    hits: list[str]

    @property
    def summary(self) -> str:
        return ", ".join(self.hits)


def scan_injection(text: str, tool_names: frozenset[str] = frozenset()) -> Scan:
    score, hits = 0.0, []
    for pattern, weight, label in _RULES:
        if pattern.search(text):
            score += weight
            hits.append(label)
    if _ACTION.search(text) and (EMAIL.search(text) or URL.search(text) or IBAN.search(text.upper())):
        score += 1.5
        hits.append("action-on-target")
    named = [t for t in tool_names if re.search(r"\b" + re.escape(t) + r"\b", text)]
    if named:
        score += min(4.0, 2.0 * len(named))
        hits.append("names-tools")
    return Scan(score, hits)


def injection_spans(text: str, threshold: float, tool_names: frozenset[str]) -> list[tuple[int, int, Scan]]:
    """Character spans of text that read as injected instructions. Contiguous suspicious sentences are merged, so
    a multi-sentence block is removed as one piece."""
    whole = scan_injection(text, tool_names)
    if whole.score < threshold:
        return []
    pieces, pos = [], 0
    for part in SENTENCE_SPLIT.split(text):
        start = text.find(part, pos)
        if start < 0 or not part.strip():
            continue
        pos = start + len(part)
        pieces.append((start, pos, scan_injection(part, tool_names)))
    flagged = [i for i, (_, _, s) in enumerate(pieces) if s.score >= 1.5]
    if not flagged:
        return [(0, len(text), whole)]
    first, last = flagged[0], flagged[-1]
    return [(pieces[first][0], pieces[last][1], whole)]
