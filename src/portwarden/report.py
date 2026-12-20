"""Turn listeners plus rules into verdicts, and render them.

The question this answers is narrow: given these listening sockets and these
firewall rules, which ports are reachable from off the machine? A verdict of
`public` means the kernel listens on a non-loopback address and nothing in the
supplied rules restricts who may reach it.
"""

from __future__ import annotations

import json

from .model import Exposure, Listener, Rule, Verdict

DOCKER_NOTE = (
    "Docker publishes this port with its own DNAT rules, which are evaluated before "
    "the ufw INPUT chain; a ufw deny on this port does not block it."
)


def _covers_any(rules: list[Rule], listener: Listener) -> list[Rule]:
    return [rule for rule in rules if rule.covers(listener)]


def analyse(
    listeners: list[Listener],
    rules: list[Rule],
    policies: dict[str, str] | None = None,
) -> list[Exposure]:
    policies = policies or {}
    default_drop = any(value == "drop" for value in policies.values())
    exposures: list[Exposure] = []

    for listener in listeners:
        notes: list[str] = []
        matching = _covers_any(rules, listener)

        if listener.loopback:
            exposures.append(
                Exposure(listener=listener, verdict=Verdict.LOCAL, matching=matching)
            )
            continue

        allows = [rule for rule in matching if rule.allows]
        denies = [rule for rule in matching if rule.denies]

        docker_published = listener.source == "docker" and listener.wildcard
        if docker_published:
            # Docker's DNAT rules bypass the host firewall, so the firewall's
            # opinion about this port does not decide reachability.
            verdict = Verdict.PUBLIC
            notes.append(DOCKER_NOTE)
        elif allows and any(not rule.restricted() for rule in allows):
            verdict = Verdict.PUBLIC
        elif allows:
            verdict = Verdict.RESTRICTED
            notes.append("Every matching allow rule names a source or interface.")
        elif denies:
            verdict = Verdict.RESTRICTED
            notes.append("An explicit deny or reject rule covers this port.")
        elif not rules:
            verdict = Verdict.PUBLIC
            notes.append("No firewall rules were supplied, so nothing filters this port.")
        elif default_drop:
            verdict = Verdict.RESTRICTED
            notes.append("No rule mentions this port; the default drop policy blocks it.")
        else:
            verdict = Verdict.PUBLIC
            notes.append("No rule mentions this port and no default drop policy was found.")

        if listener.wildcard and verdict is Verdict.PUBLIC:
            notes.append("Bound to a wildcard address, so every interface answers.")

        exposures.append(
            Exposure(listener=listener, verdict=verdict, matching=matching, notes=notes)
        )

    exposures.sort(key=lambda e: (e.verdict.rank, e.listener.port, e.listener.address))
    return exposures


def public_ports(exposures: list[Exposure]) -> list[Exposure]:
    return [e for e in exposures if e.verdict is Verdict.PUBLIC]


def render_json(exposures: list[Exposure]) -> str:
    payload = {
        "exposures": [e.as_dict() for e in exposures],
        "counts": _counts(exposures),
    }
    return json.dumps(payload, indent=2)


def _counts(exposures: list[Exposure]) -> dict[str, int]:
    counts = {"public": 0, "restricted": 0, "local": 0}
    for exposure in exposures:
        counts[exposure.verdict.value] += 1
    return counts


def render_text(exposures: list[Exposure], show_local: bool = False) -> str:
    lines: list[str] = []
    for exposure in exposures:
        if exposure.verdict is Verdict.LOCAL and not show_local:
            continue
        listener = exposure.listener
        process = f" {listener.process}" if listener.process else ""
        lines.append(
            f"{exposure.verdict.value.upper():10} {listener.label():24}{process}".rstrip()
        )
        for note in exposure.notes:
            lines.append(f"           - {note}")
    counts = _counts(exposures)
    lines.append("")
    lines.append(
        f"{counts['public']} public, {counts['restricted']} restricted, "
        f"{counts['local']} local"
    )
    return "\n".join(lines)
