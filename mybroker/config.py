"""Loads policy.yaml and reloads it when it changes, so policy can change at runtime without a restart."""

from __future__ import annotations

import hashlib
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_POLICY = Path(__file__).with_name("policy.yaml")


@dataclass(frozen=True)
class Policy:
    raw: dict
    sha256: str
    path: str

    def __getitem__(self, key):
        return self.raw[key]

    def get(self, key, default=None):
        return self.raw.get(key, default)

    def level(self, classification: str | None) -> int:
        order = self.raw["classifications"]
        return (
            order.index(classification) if classification in order else order.index(self.raw["default_classification"])
        )

    def agent(self, agent_id: str) -> dict:
        return self.raw["agents"].get(
            agent_id, {"departments": [], "tools": [], "step_up_tools": [], "read_grants": []}
        )


class PolicyStore:
    """Thread-safe holder of the current policy. A file that fails to parse or validate is rejected and the last
    good policy stays in force (reported through on_reload with ok=False)."""

    def __init__(
        self, path: str | os.PathLike | None = None, on_reload: Callable[[Policy | None, str, bool], None] | None = None
    ):
        self.path = Path(path or os.environ.get("BROKER_POLICY_FILE") or DEFAULT_POLICY)
        self.on_reload = on_reload
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._policy: Policy | None = None

    def current(self) -> Policy:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            mtime = None
        if self._policy is not None and mtime == self._mtime:
            return self._policy
        with self._lock:
            if self._policy is None or mtime != self._mtime:
                self._load(mtime)
        assert self._policy is not None
        return self._policy

    def _load(self, mtime: float | None) -> None:
        previous = self._policy
        try:
            text = self.path.read_bytes()
            raw = yaml.safe_load(text)
            validate(raw)
        except Exception as e:
            self._mtime = mtime
            if previous is None:
                raise
            if self.on_reload:
                self.on_reload(previous, f"rejected policy change in {self.path.name}: {e}", False)
            return
        self._policy = Policy(raw, hashlib.sha256(text).hexdigest(), str(self.path))
        self._mtime = mtime
        if self.on_reload:
            what = "loaded" if previous is None else f"reloaded (was {previous.sha256[:12]})"
            self.on_reload(self._policy, f"policy {what}: {self.path.name} sha256 {self._policy.sha256[:12]}", True)


REQUIRED_KEYS = (
    "classifications",
    "default_classification",
    "corporate_domains",
    "agents",
    "risk_thresholds",
    "weights",
)


def validate(raw) -> None:
    if not isinstance(raw, dict):
        raise TypeError("policy must be a mapping")
    missing = [k for k in REQUIRED_KEYS if k not in raw]
    if missing:
        raise ValueError(f"missing keys: {', '.join(missing)}")
    if raw["default_classification"] not in raw["classifications"]:
        raise ValueError("default_classification is not one of classifications")
    for agent_id, profile in raw["agents"].items():
        for key in ("departments", "tools"):
            if not isinstance(profile.get(key, []), list):
                raise TypeError(f"agents.{agent_id}.{key} must be a list")
        for grant in profile.get("read_grants", []):
            if grant.get("max") not in raw["classifications"]:
                raise ValueError(f"agents.{agent_id}: read grant {grant} has an unknown max classification")
