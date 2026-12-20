"""Reader for Docker published ports, and for loading saved captures."""

from __future__ import annotations

import re
from pathlib import Path

from .model import Listener


_DOCKER_PORT = re.compile(
    r"(?:(?P<host_ip>\d+\.\d+\.\d+\.\d+|::):)?(?P<host_port>\d+)->(?P<container_port>\d+)/(?P<proto>tcp|udp)"
)


def read_docker_ports(text: str) -> list[Listener]:
    """Parse `docker ps --format '{{.Names}}\t{{.Ports}}'` output.

    A published port with no host IP is bound to 0.0.0.0 and therefore reachable
    from outside the host, which is the single most common accidental exposure.
    """
    listeners: list[Listener] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        name = parts[0].strip() if parts else ""
        ports = parts[1] if len(parts) > 1 else ""
        for match in _DOCKER_PORT.finditer(ports):
            host_ip = match.group("host_ip") or "0.0.0.0"
            # `docker ps` prints the same publication twice, once as `0.0.0.0:8080`
            # and once as `:::8080`. They are one exposure, so the v6 form is dropped.
            if host_ip == "::":
                continue
            listeners.append(
                Listener(
                    address=host_ip,
                    port=int(match.group("host_port")),
                    process=f"docker:{name}" if name else "docker",
                    proto=match.group("proto"),
                    source="docker",
                )
            )
    return listeners


def read_file(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")
