"""The shared model: a listening socket, the rules that cover it, and a verdict."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    PUBLIC = "public"
    RESTRICTED = "restricted"
    LOCAL = "local"

    @property
    def rank(self) -> int:
        return {"public": 0, "restricted": 1, "local": 2}[self.value]


@dataclass(frozen=True)
class Listener:
    """One listening socket as reported by the kernel or by a container runtime."""

    address: str
    port: int
    process: str = ""
    proto: str = "tcp"
    source: str = "ss"

    @property
    def wildcard(self) -> bool:
        return self.address in {"0.0.0.0", "::", "*"}

    @property
    def loopback(self) -> bool:
        return self.address.startswith("127.") or self.address in {"::1", "localhost"}

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.address, self.port, self.proto)

    def label(self) -> str:
        return f"{self.address}:{self.port}/{self.proto}"


@dataclass(frozen=True)
class Rule:
    """One firewall rule, normalized across ufw and nftables."""

    action: str
    port: int | None = None
    proto: str | None = None
    source: str | None = None
    interface: str | None = None
    origin: str = ""

    @property
    def allows(self) -> bool:
        return self.action.lower() in {"allow", "accept"}

    @property
    def denies(self) -> bool:
        return self.action.lower() in {"deny", "reject", "drop"}

    def covers(self, listener: Listener) -> bool:
        """True when this rule's port and protocol match the listener."""
        if self.port is not None and self.port != listener.port:
            return False
        if self.proto is not None and self.proto != listener.proto:
            return False
        return True

    def restricted(self) -> bool:
        """A rule that names a source or interface is not open to the world."""
        return bool(self.source or self.interface)


@dataclass
class Exposure:
    listener: Listener
    verdict: Verdict
    matching: list[Rule] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return self.verdict is not Verdict.LOCAL

    def as_dict(self) -> dict[str, object]:
        return {
            "address": self.listener.address,
            "port": self.listener.port,
            "proto": self.listener.proto,
            "process": self.listener.process,
            "source": self.listener.source,
            "verdict": self.verdict.value,
            "rules": [
                {
                    "action": rule.action,
                    "port": rule.port,
                    "proto": rule.proto,
                    "source": rule.source,
                    "interface": rule.interface,
                    "origin": rule.origin,
                }
                for rule in self.matching
            ],
            "notes": list(self.notes),
        }
