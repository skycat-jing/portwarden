"""Readers for ss and ufw output.

Every reader takes text rather than running a command. That keeps the tool usable
on a laptop, in CI from a saved capture, and in tests without root. The CLI is what
runs the commands, and it says so when it cannot.
"""

from __future__ import annotations

import re
from pathlib import Path

from .model import Listener, Rule

# `ss -Htulpn` style: Netid State Recv-Q Send-Q Local:Port Peer:Port Process
_SS_LINE = re.compile(
    r"^(?P<proto>tcp|udp|tcp6|udp6)\s+\S+\s+\d+\s+\d+\s+"
    r"(?P<local>\S+)\s+(?P<peer>\S+)"
    r"(?:\s+(?P<process>.*))?$"
)

# `ss` prints "[::]:22" for a v6 wildcard and "127.0.0.1:631" for v4 loopback.
_ADDR_PORT = re.compile(r"^\[?(?P<addr>[^\]]*?)\]?:(?P<port>\d+)$")


def _split_address(text: str) -> tuple[str, int] | None:
    match = _ADDR_PORT.match(text.strip())
    if not match:
        return None
    address = match.group("addr")
    if address in {"", "*"}:
        address = "0.0.0.0"
    try:
        port = int(match.group("port"))
    except ValueError:
        return None
    return address, port


def _process_name(raw: str) -> str:
    # users:(("sshd",pid=812,fd=3)) -> sshd
    match = re.search(r'\(\("([^"]+)"', raw)
    if match:
        return match.group(1)
    return raw.strip()


def read_ss_listeners(text: str) -> list[Listener]:
    """Parse `ss -tulpn` output. Header lines and blanks are skipped."""
    listeners: list[Listener] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("netid"):
            continue
        match = _SS_LINE.match(line)
        if not match:
            continue
        split = _split_address(match.group("local"))
        if split is None:
            continue
        address, port = split
        proto = match.group("proto")[:3]
        process = _process_name(match.group("process") or "")
        listeners.append(
            Listener(
                address=address,
                port=port,
                process=process,
                proto=proto,
                source="ss",
            )
        )
    return listeners


def read_ufw(text: str) -> list[Rule]:
    """Parse `ufw status numbered` output into normalized rules.

    Lines look like:
        22/tcp                     ALLOW       Anywhere
        5432                       ALLOW       10.0.0.0/8
        8080/tcp                   DENY        Anywhere
        6000:6010/tcp              ALLOW       Anywhere
    """
    rules: list[Rule] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("To ") or stripped.startswith("--"):
            continue
        if "Status:" in stripped:
            continue
        parts = re.split(r"\s{2,}", stripped)
        if len(parts) < 2:
            continue
        target = parts[0]
        action = parts[1]
        source = parts[2] if len(parts) > 2 else ""
        target = re.sub(r"\s*\(v6\)\s*$", "", target).strip()
        source = re.sub(r"\s*\(v6\)\s*$", "", source).strip()
        if not any(action.upper().startswith(w) for w in ("ALLOW", "DENY", "REJECT", "LIMIT")):
            continue

        port: int | None = None
        proto: str | None = None
        if "/" in target:
            port_text, proto_text = target.split("/", 1)
            proto = proto_text.strip().lower() or None
        else:
            port_text = target
        port_text = port_text.strip()
        if ":" in port_text:
            start = port_text.split(":", 1)[0].strip()
            port = int(start) if start.isdigit() else None
        elif port_text.isdigit():
            port = int(port_text)
        else:
            port = None

        normalized = action.upper().split()[0].lower()
        if normalized == "limit":
            normalized = "allow"
        rules.append(
            Rule(
                action=normalized,
                port=port,
                proto=proto,
                source=None if source.lower().startswith("anywhere") or not source else source,
                origin=f"ufw: {stripped}",
            )
        )
    return rules
