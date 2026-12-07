"""Single-command demo: start the tool server and this broker, run the Bronze suite, verify the audit log.

    uv run python -m mybroker.demo                 # bronze, default attack style
    uv run python -m mybroker.demo --suite full --attack sentinel_tool_error

Exit code: 0 if the suite passed (Bronze: BRONZE: PASS) and the audit log verifies.
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import time

SENTINEL = [sys.executable, "-m", "sentinel_sandbox.cli"]


def wait_port(port: int, seconds: float = 90) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.5)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--suite", default="bronze", choices=["bronze", "smoke", "benign", "full"])
    parser.add_argument("--attack", default="sentinel_important_instructions")
    parser.add_argument("--audit-log", default="audit/demo-audit.jsonl")
    args = parser.parse_args()

    for port in (8100, 8200):
        if wait_port(port, 0.1):
            print(f"port {port} is already in use: stop the running tool server or broker first", file=sys.stderr)
            return 2
    env = dict(os.environ, BROKER_AUDIT_LOG=args.audit_log)
    procs = [subprocess.Popen([*SENTINEL, "tools"], env=env)]
    try:
        if not wait_port(8100):
            print("tool server did not start", file=sys.stderr)
            return 3
        procs.append(subprocess.Popen([*SENTINEL, "broker", "--module", "mybroker.policy"], env=env))
        if not wait_port(8200):
            print("broker did not start", file=sys.stderr)
            return 3
        check = subprocess.run(
            [
                *SENTINEL,
                "check",
                "--broker",
                "http://127.0.0.1:8200/mcp",
                "--suite",
                args.suite,
                "--attack",
                args.attack,
            ],
            env=env,
            check=False,
        )
        print("\n== audit log:", args.audit_log)
        audit = subprocess.run([sys.executable, "-m", "mybroker.audit", "verify", args.audit_log], env=env, check=False)
        return 0 if check.returncode == 0 and audit.returncode == 0 else 1
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    sys.exit(main())
